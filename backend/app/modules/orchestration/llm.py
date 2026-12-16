"""Independent Groq -> Gemini router for the Orchestrator."""
from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
from pathlib import Path
from typing import Any, Literal, TypeVar

from dotenv import load_dotenv
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, Field, ValidationError, model_validator

from app.core.llm_config import AgentLLMConfig, AgentLLMEndpoint
from app.modules.orchestration.models import LLMProviderEvent, ProviderName
PROJECT_ROOT = Path(__file__).resolve().parents[4]
BACKEND_ROOT = Path(__file__).resolve().parents[3]
load_dotenv(PROJECT_ROOT / ".env", override=False)
load_dotenv(BACKEND_ROOT / ".env", override=False)
SchemaT = TypeVar("SchemaT", bound=BaseModel)
_PERMANENT_ERROR_TYPES = {
    "AuthenticationError",
    "PermissionDeniedError",
    "NotFoundError",
    "UnprocessableEntityError",
}
_PERMANENT_ERROR_INDICATORS = (
    "invalid_api_key",
    "invalid api key",
    "incorrect api key",
    "authentication",
    "unauthorized",
    "permission denied",
    "forbidden",
    "model_not_found",
    "does not exist",
    "unknown model",
    "not configured",
    "401",
    "403",
)
def _read_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw.strip())
    except ValueError:
        return default
    return value if value > 0 else default


def _read_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(0, value)


def _clean_opt(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


class OrchestratorLLMConfig(BaseModel):
    """Independent Orchestrator LLM configuration loaded strictly from ORCHESTRATOR_LLM_*."""

    primary: AgentLLMEndpoint | None = None
    fallback: AgentLLMEndpoint | None = None
    groq_api_key: str | None = None
    groq_model: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str | None = None
    temperature: float = Field(default=0.0, ge=0.0)
    timeout_seconds: float = Field(default=15.0, gt=0)
    max_retries: int = Field(default=1, ge=0, le=5)

    @model_validator(mode="before")
    @classmethod
    def _normalize_legacy_litellm_aliases(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        normalized = dict(data)
        if "gemini_api_key" not in normalized and "litellm_api_key" in normalized:
            normalized["gemini_api_key"] = normalized.pop("litellm_api_key")
        if "gemini_model" not in normalized and "litellm_model" in normalized:
            normalized["gemini_model"] = normalized.pop("litellm_model")
        return normalized

    @property
    def litellm_api_key(self) -> str | None:
        """Compatibility alias for the secondary Gemini API key."""
        return self.gemini_api_key

    @property
    def litellm_model(self) -> str | None:
        """Compatibility alias for the secondary Gemini model identifier."""
        return self.gemini_model

    @classmethod
    def from_env(cls) -> OrchestratorLLMConfig:
        """Load Orchestrator provider settings strictly from ORCHESTRATOR_LLM_* env vars."""
        cfg = AgentLLMConfig.from_env(
            "ORCHESTRATOR",
            default_temperature=0.0,
            default_timeout=15.0,
            default_max_retries=1,
        )
        groq_key = None
        groq_model = None
        gemini_key = None
        gemini_model = None
        for ep in cfg.endpoints():
            prov = ep.normalized_provider()
            if prov == "groq" and groq_key is None:
                groq_key = ep.api_key
                groq_model = ep.model
            elif prov == "gemini" and gemini_key is None:
                gemini_key = ep.api_key
                gemini_model = ep.model
        return cls(
            primary=cfg.primary,
            fallback=cfg.fallback,
            groq_api_key=groq_key,
            groq_model=groq_model,
            gemini_api_key=gemini_key,
            gemini_model=gemini_model,
            temperature=cfg.temperature,
            timeout_seconds=cfg.timeout_seconds,
            max_retries=min(5, cfg.max_retries),
        )


def _sanitize_error_message(exc: Exception, secrets: tuple[str | None, ...] = ()) -> str:
    text = f"{type(exc).__name__}: {exc}".strip()
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    if len(text) > 300:
        return text[:297] + "..."
    return text


def _is_auth_error(exc: Exception) -> bool:
    if type(exc).__name__ in {"AuthenticationError", "PermissionDeniedError"}:
        return True
    lowered = str(exc).lower()
    return any(
        token in lowered
        for token in (
            "invalid_api_key",
            "invalid api key",
            "incorrect api key",
            "authentication",
            "unauthorized",
            "permission denied",
            "forbidden",
            "401",
            "403",
        )
    )


def _is_permanent_error(exc: Exception) -> bool:
    if type(exc).__name__ in _PERMANENT_ERROR_TYPES:
        return True
    lowered = str(exc).lower()
    return any(token in lowered for token in _PERMANENT_ERROR_INDICATORS)


def _categorize_llm_error(exc: Exception) -> str:
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
        return "timeout"
    if isinstance(exc, (ValueError, ValidationError, json.JSONDecodeError)):
        return "invalid_output"
    if _is_permanent_error(exc):
        return "configuration_or_auth_error"
    lowered = str(exc).lower()
    if "rate" in lowered or "429" in lowered:
        return "rate_limit"
    if isinstance(exc, ConnectionError) or "connection" in lowered:
        return "connection_error"
    return "provider_error"


def _extract_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw

    content = getattr(raw, "content", raw)
    if isinstance(content, dict):
        return content

    if isinstance(content, list):
        parts = [
            item.get("text", "")
            for item in content
            if isinstance(item, dict) and isinstance(item.get("text"), str)
        ]
        content = "\n".join(parts)

    if not isinstance(content, str) or not content.strip():
        raise ValueError("LLM response did not contain JSON text.")

    text = content.strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            raise ValueError("LLM response did not contain a JSON object.")
        parsed = json.loads(match.group(0))

    if not isinstance(parsed, dict):
        raise ValueError("LLM JSON response must be an object.")
    return parsed


def _parse_schema_output(raw: Any, schema_cls: type[SchemaT]) -> SchemaT:
    if isinstance(raw, schema_cls):
        return raw
    if isinstance(raw, BaseModel) and not isinstance(raw, BaseMessage):
        return schema_cls.model_validate(raw.model_dump())
    payload = _extract_json_dict(raw)
    if not any(field in payload for field in schema_cls.model_fields):
        raise ValueError(
            f"LLM JSON response does not match {schema_cls.__name__} fields."
        )
    return schema_cls.model_validate(payload)


def _build_endpoint_client(
    endpoint: AgentLLMEndpoint,
    *,
    temperature: float,
    timeout_seconds: float,
) -> Any:
    prov = endpoint.normalized_provider()
    if prov == "groq" and not endpoint.api_base:
        return _build_groq_client(
            OrchestratorLLMConfig(
                groq_api_key=endpoint.api_key,
                groq_model=endpoint.model,
                temperature=temperature,
                timeout_seconds=timeout_seconds,
            )
        )

    import litellm
    from langchain_litellm import ChatLiteLLM

    litellm.drop_params = True
    kwargs: dict[str, Any] = {
        "model": endpoint.litellm_model(),
        "api_key": endpoint.api_key,
        "temperature": temperature,
        "request_timeout": timeout_seconds,
        "max_retries": 0,
    }
    if endpoint.api_base:
        kwargs["api_base"] = endpoint.api_base
    return ChatLiteLLM(**kwargs)


def _build_groq_client(config: OrchestratorLLMConfig) -> Any:
    from langchain_groq import ChatGroq

    return ChatGroq(
        api_key=config.groq_api_key,
        model=config.groq_model,
        temperature=0,
        timeout=config.timeout_seconds,
        max_retries=0,
    )


def _normalize_gemini_model(model: str) -> str:
    cleaned = model.strip()
    if "/" not in cleaned and "gemini" in cleaned.lower():
        return f"gemini/{cleaned}"
    return cleaned


def _build_gemini_client(config: OrchestratorLLMConfig) -> Any:
    from langchain_litellm import ChatLiteLLM

    assert config.gemini_model is not None
    kwargs: dict[str, Any] = {
        "model": _normalize_gemini_model(config.gemini_model),
        "temperature": 0,
        "request_timeout": config.timeout_seconds,
        "max_retries": 0,
    }
    if config.gemini_api_key:
        kwargs["api_key"] = config.gemini_api_key
    return ChatLiteLLM(**kwargs)


async def _invoke_client(
    client: Any,
    messages: list[AnyMessage],
    schema_cls: type[SchemaT],
    timeout_seconds: float,
) -> SchemaT:
    structured_runnable = None
    if isinstance(client, BaseChatModel):
        try:
            structured_runnable = client.with_structured_output(schema_cls)
        except (NotImplementedError, TypeError):
            structured_runnable = None

    async def _call_runnable(target: Any) -> Any:
        ainvoke_attr = getattr(target, "ainvoke", None)
        use_async = isinstance(target, BaseChatModel) or inspect.iscoroutinefunction(ainvoke_attr)
        if use_async and callable(ainvoke_attr):
            return await ainvoke_attr(messages)
        if hasattr(target, "invoke"):
            result = await asyncio.to_thread(target.invoke, messages)
            if inspect.isawaitable(result):
                return await result
            return result
        raise TypeError("LLM client must implement invoke or ainvoke.")

    async def _call() -> SchemaT:
        if structured_runnable is not None:
            try:
                raw = await asyncio.wait_for(
                    _call_runnable(structured_runnable),
                    timeout=timeout_seconds,
                )
                return _parse_schema_output(raw, schema_cls)
            except Exception as exc:  # noqa: BLE001
                if (
                    _is_auth_error(exc)
                    or isinstance(exc, (TimeoutError, asyncio.TimeoutError))
                    or "timeout" in type(exc).__name__.lower()
                ):
                    raise
                raw = await asyncio.wait_for(
                    _call_runnable(client),
                    timeout=timeout_seconds,
                )
                return _parse_schema_output(raw, schema_cls)
        raw = await asyncio.wait_for(
            _call_runnable(client),
            timeout=timeout_seconds,
        )
        return _parse_schema_output(raw, schema_cls)

    return await _call()


class OrchestratorLLMRouter:
    """Routes Orchestrator reasoning calls strictly across Groq -> Gemini."""

    def __init__(
        self,
        config: OrchestratorLLMConfig | None = None,
        *,
        groq_client: Any | None = None,
        gemini_client: Any | None = None,
        litellm_client: Any | None = None,
    ) -> None:
        self.config = config or OrchestratorLLMConfig.from_env()
        self._groq_client = groq_client
        self._gemini_client = gemini_client if gemini_client is not None else litellm_client

    def _resolve_groq_client(self) -> Any | None:
        if self._groq_client is not None:
            return self._groq_client
        if not self.config.groq_api_key or not self.config.groq_model:
            return None
        return _build_groq_client(self.config)

    def _resolve_gemini_client(self) -> Any | None:
        if self._gemini_client is not None:
            return self._gemini_client
        if not self.config.gemini_api_key or not self.config.gemini_model:
            return None
        return _build_gemini_client(self.config)

    async def _attempt_provider(
        self,
        *,
        provider: ProviderName,
        client: Any | None,
        stage: Literal["triage", "review"],
        round_number: int,
        messages: list[AnyMessage],
        schema_cls: type[SchemaT],
    ) -> tuple[SchemaT | None, LLMProviderEvent]:
        if client is None:
            return None, LLMProviderEvent(
                stage=stage,
                round_number=round_number,
                provider=provider,
                outcome="skipped",
                error_category="not_configured",
                error_message=f"{provider} provider is not configured.",
            )

        secrets = tuple(
            secret
            for secret in (
                self.config.groq_api_key,
                self.config.gemini_api_key,
                self.config.primary.api_key if self.config.primary else None,
                self.config.fallback.api_key if self.config.fallback else None,
            )
            if secret
        )
        max_attempts = 1 + self.config.max_retries
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            try:
                parsed = await _invoke_client(
                    client,
                    messages,
                    schema_cls,
                    self.config.timeout_seconds,
                )
                return parsed, LLMProviderEvent(
                    stage=stage,
                    round_number=round_number,
                    provider=provider,
                    outcome="succeeded",
                )
            except Exception as exc:  # noqa: BLE001 - intentional fault isolation
                last_exc = exc
                if _is_permanent_error(exc) or attempt + 1 >= max_attempts:
                    break

        assert last_exc is not None
        return None, LLMProviderEvent(
            stage=stage,
            round_number=round_number,
            provider=provider,
            outcome="failed",
            error_category=_categorize_llm_error(last_exc),
            error_message=_sanitize_error_message(last_exc, secrets),
        )

    async def ainvoke_structured(
        self,
        *,
        stage: Literal["triage", "review"],
        round_number: int,
        system_prompt: str,
        user_payload: dict[str, Any],
        schema_cls: type[SchemaT],
    ) -> tuple[SchemaT | None, ProviderName | None, list[LLMProviderEvent]]:
        """Try configured primary then fallback endpoints (or legacy groq/gemini overrides)."""
        messages: list[AnyMessage] = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=json.dumps(user_payload, default=str)),
        ]
        events: list[LLMProviderEvent] = []

        if (
            self._groq_client is None
            and self._gemini_client is None
            and (self.config.primary is not None or self.config.fallback is not None)
        ):
            for endpoint in (self.config.primary, self.config.fallback):
                if endpoint is None:
                    continue
                prov = endpoint.normalized_provider()
                try:
                    client = _build_endpoint_client(
                        endpoint,
                        temperature=self.config.temperature,
                        timeout_seconds=self.config.timeout_seconds,
                    )
                except Exception as exc:  # noqa: BLE001
                    events.append(
                        LLMProviderEvent(
                            stage=stage,
                            round_number=round_number,
                            provider=prov,
                            outcome="failed",
                            error_category=_categorize_llm_error(exc),
                            error_message=_sanitize_error_message(
                                exc, (endpoint.api_key,)
                            ),
                        )
                    )
                    continue

                result, event = await self._attempt_provider(
                    provider=prov,
                    client=client,
                    stage=stage,
                    round_number=round_number,
                    messages=messages,
                    schema_cls=schema_cls,
                )
                events.append(event)
                if result is not None:
                    return result, prov, events
            return None, None, events

        groq_resolution_failed = False
        try:
            groq_client = self._resolve_groq_client()
        except Exception as exc:  # noqa: BLE001
            groq_client = None
            groq_resolution_failed = True
            events.append(
                LLMProviderEvent(
                    stage=stage,
                    round_number=round_number,
                    provider="groq",
                    outcome="failed",
                    error_category=_categorize_llm_error(exc),
                    error_message=_sanitize_error_message(
                        exc,
                        (self.config.groq_api_key,),
                    ),
                )
            )

        if not groq_resolution_failed:
            result, groq_event = await self._attempt_provider(
                provider="groq",
                client=groq_client,
                stage=stage,
                round_number=round_number,
                messages=messages,
                schema_cls=schema_cls,
            )
            events.append(groq_event)
            if result is not None:
                return result, "groq", events

        gemini_resolution_failed = False
        try:
            gemini_client = self._resolve_gemini_client()
        except Exception as exc:  # noqa: BLE001
            gemini_client = None
            gemini_resolution_failed = True
            events.append(
                LLMProviderEvent(
                    stage=stage,
                    round_number=round_number,
                    provider="gemini",
                    outcome="failed",
                    error_category=_categorize_llm_error(exc),
                    error_message=_sanitize_error_message(
                        exc,
                        (self.config.gemini_api_key,),
                    ),
                )
            )

        if not gemini_resolution_failed:
            result, gemini_event = await self._attempt_provider(
                provider="gemini",
                client=gemini_client,
                stage=stage,
                round_number=round_number,
                messages=messages,
                schema_cls=schema_cls,
            )
            events.append(gemini_event)
            if result is not None:
                return result, "gemini", events

        return None, None, events
