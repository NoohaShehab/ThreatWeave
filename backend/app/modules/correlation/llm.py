"""Groq -> Gemini LLM configuration and structured router for the Correlator."""
from __future__ import annotations

import asyncio
import inspect
import json
import os
from pathlib import Path
import re
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

from dotenv import load_dotenv
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import AnyMessage, BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel, Field, ValidationError

from app.core.llm_config import AgentLLMConfig, AgentLLMEndpoint
from app.modules.correlation.schemas.reports import CorrelatorLLMProviderEvent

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


def _clean_opt(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _read_float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = float(raw.strip())
    except ValueError:
        return default
    return val if val > 0 else default


def _read_int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(0, val)


class CorrelatorLLMConfig(BaseModel):
    """Strict per-agent LLM runtime configuration for the Correlator."""

    primary: AgentLLMEndpoint | None = None
    fallback: AgentLLMEndpoint | None = None
    groq_api_key: str | None = None
    groq_model: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str | None = None
    packet_api_key: str | None = None
    packet_model: str | None = None
    packet_api_base: str | None = None
    temperature: float = Field(default=0.0, ge=0.0)
    timeout_seconds: float = Field(default=30.0, gt=0)
    max_retries: int = Field(default=1, ge=0, le=5)

    @classmethod
    def from_env(cls) -> CorrelatorLLMConfig:
        cfg = AgentLLMConfig.from_env(
            "CORRELATOR",
            default_temperature=0.0,
            default_timeout=30.0,
            default_max_retries=1,
        )
        groq_key = groq_model = gemini_key = gemini_model = packet_key = packet_model = packet_base = None
        for ep in cfg.endpoints():
            prov = ep.normalized_provider()
            if prov == "groq" and groq_key is None and not ep.api_base:
                groq_key = ep.api_key
                groq_model = ep.model
            elif prov == "gemini" and gemini_key is None:
                gemini_key = ep.api_key
                gemini_model = ep.model
            elif ep.api_base and packet_key is None:
                packet_key = ep.api_key
                packet_model = ep.model
                packet_base = ep.api_base
        return cls(
            primary=cfg.primary,
            fallback=cfg.fallback,
            groq_api_key=groq_key,
            groq_model=groq_model,
            gemini_api_key=gemini_key,
            gemini_model=gemini_model,
            packet_api_key=packet_key,
            packet_model=packet_model,
            packet_api_base=packet_base,
            temperature=cfg.temperature,
            timeout_seconds=cfg.timeout_seconds,
            max_retries=min(5, cfg.max_retries),
        )


@runtime_checkable
class CorrelatorLLMRouterProtocol(Protocol):
    """Structural contract for Correlator structured LLM routing."""

    async def ainvoke_structured(
        self,
        *,
        stage: Literal["investigate", "correlate"],
        round_number: int,
        system_prompt: str,
        user_payload: dict[str, Any],
        schema_cls: type[SchemaT],
    ) -> tuple[SchemaT | None, str | None, list[CorrelatorLLMProviderEvent]]:
        ...


def _sanitize_error(exc: Exception, secrets: tuple[str | None, ...] = ()) -> str:
    text = f"{type(exc).__name__}: {exc}".strip()
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text[:297] + "..." if len(text) > 300 else text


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


def _categorize_error(exc: Exception) -> str:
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
        raise ValueError("LLM response was empty or missing JSON text.")
    text = content.strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            raise ValueError("LLM response did not contain a valid JSON object.")
        parsed = json.loads(match.group(0))
    if not isinstance(parsed, dict):
        raise ValueError("LLM JSON response must be a JSON object.")
    return parsed


def _parse_schema(raw: Any, schema_cls: type[SchemaT]) -> SchemaT:
    if isinstance(raw, schema_cls):
        return raw
    if isinstance(raw, BaseModel) and not isinstance(raw, BaseMessage):
        return schema_cls.model_validate(raw.model_dump())
    payload = _extract_json_dict(raw)
    if not any(field in payload for field in schema_cls.model_fields):
        raise ValueError(
            f"LLM JSON response does not contain expected {schema_cls.__name__} fields."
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
        from langchain_groq import ChatGroq

        return ChatGroq(
            api_key=endpoint.api_key,
            model=endpoint.model,
            temperature=temperature,
            timeout=timeout_seconds,
            max_retries=0,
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


def _build_groq_client(config: CorrelatorLLMConfig) -> Any:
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


def _build_gemini_client(config: CorrelatorLLMConfig) -> Any:
    import litellm
    from langchain_litellm import ChatLiteLLM

    litellm.drop_params = True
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


def _normalize_packet_model(model: str) -> str:
    cleaned = model.strip()
    return cleaned if cleaned.startswith("openai/") else f"openai/{cleaned}"


def _build_packet_client(config: CorrelatorLLMConfig) -> Any:
    import litellm
    from langchain_litellm import ChatLiteLLM

    litellm.drop_params = True
    assert config.packet_model is not None
    kwargs: dict[str, Any] = {
        "model": _normalize_packet_model(config.packet_model),
        "temperature": 0,
        "request_timeout": config.timeout_seconds,
        "max_retries": 0,
        "api_base": config.packet_api_base or "https://api.packet.ai/v1",
    }
    if config.packet_api_key:
        kwargs["api_key"] = config.packet_api_key
    return ChatLiteLLM(**kwargs)


async def _invoke_structured_client(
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
        use_async = isinstance(target, BaseChatModel) or inspect.iscoroutinefunction(
            ainvoke_attr
        )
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
                return _parse_schema(raw, schema_cls)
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
                return _parse_schema(raw, schema_cls)
        raw = await asyncio.wait_for(
            _call_runnable(client),
            timeout=timeout_seconds,
        )
        return _parse_schema(raw, schema_cls)

    return await _call()


async def _invoke_raw_client(
    client: Any,
    messages: list[AnyMessage],
    timeout_seconds: float,
) -> Any:
    ainvoke_attr = getattr(client, "ainvoke", None)
    use_async = isinstance(client, BaseChatModel) or inspect.iscoroutinefunction(
        ainvoke_attr
    )

    async def _call():
        if use_async and callable(ainvoke_attr):
            return await ainvoke_attr(messages)
        if hasattr(client, "invoke"):
            result = await asyncio.to_thread(client.invoke, messages)
            if inspect.isawaitable(result):
                return await result
            return result
        raise TypeError("LLM client must implement invoke or ainvoke.")

    return await asyncio.wait_for(_call(), timeout=timeout_seconds)


class CorrelatorLLMRouter:
    """Routes Correlator LLM calls across Groq primary -> Gemini fallback."""

    def __init__(
        self,
        config: CorrelatorLLMConfig | None = None,
        *,
        groq_client: Any | None = None,
        gemini_client: Any | None = None,
        litellm_client: Any | None = None,
        packet_client: Any | None = None,
    ) -> None:
        self.config = config or CorrelatorLLMConfig.from_env()
        self._groq_client = groq_client
        self._gemini_client = gemini_client if gemini_client is not None else litellm_client
        self._packet_client = packet_client

    def resolve_primary_tool_client(self) -> Any | None:
        """Return a client suitable for tool binding if configured."""
        clients = self.resolve_tool_clients()
        return clients[0][1] if clients else None

    def resolve_tool_clients(self) -> list[tuple[str, Any]]:
        """Return ordered configured clients (primary, then fallback) for tool binding."""
        if (
            self._groq_client is None
            and self._gemini_client is None
            and self._packet_client is None
            and (self.config.primary is not None or self.config.fallback is not None)
        ):
            clients: list[tuple[str, Any]] = []
            for ep in (self.config.primary, self.config.fallback):
                if ep is None:
                    continue
                try:
                    client = _build_endpoint_client(
                        ep,
                        temperature=self.config.temperature,
                        timeout_seconds=self.config.timeout_seconds,
                    )
                    clients.append((ep.normalized_provider(), client))
                except Exception:  # noqa: BLE001
                    continue
            return clients

        clients = []
        for provider, resolver in (
            ("groq", self._resolve_groq_safe),
            ("gemini", self._resolve_gemini_safe),
            ("packet", self._resolve_packet_safe),
        ):
            try:
                client = resolver()
            except Exception:  # noqa: BLE001
                client = None
            if client is not None:
                clients.append((provider, client))
        return clients

    def _resolve_groq_safe(self) -> Any | None:
        if self._groq_client is not None:
            return self._groq_client
        if not self.config.groq_api_key or not self.config.groq_model:
            return None
        return _build_groq_client(self.config)

    def _resolve_gemini_safe(self) -> Any | None:
        if self._gemini_client is not None:
            return self._gemini_client
        if not self.config.gemini_api_key or not self.config.gemini_model:
            return None
        return _build_gemini_client(self.config)

    def _resolve_packet_safe(self) -> Any | None:
        if self._packet_client is not None:
            return self._packet_client
        if not self.config.packet_api_key or not self.config.packet_model:
            return None
        return _build_packet_client(self.config)

    async def _attempt_provider(
        self,
        *,
        provider: str,
        client: Any | None,
        stage: Literal["investigate", "correlate"],
        round_number: int,
        messages: list[AnyMessage],
        schema_cls: type[SchemaT],
    ) -> tuple[SchemaT | None, CorrelatorLLMProviderEvent]:
        if client is None:
            return None, CorrelatorLLMProviderEvent(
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
                self.config.packet_api_key,
                self.config.primary.api_key if self.config.primary else None,
                self.config.fallback.api_key if self.config.fallback else None,
            )
            if secret
        )
        max_attempts = 1 + self.config.max_retries
        last_exc: Exception | None = None

        for attempt in range(max_attempts):
            try:
                parsed = await _invoke_structured_client(
                    client,
                    messages,
                    schema_cls,
                    self.config.timeout_seconds,
                )
                return parsed, CorrelatorLLMProviderEvent(
                    stage=stage,
                    round_number=round_number,
                    provider=provider,
                    outcome="succeeded",
                )
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if _is_permanent_error(exc) or attempt + 1 >= max_attempts:
                    break

        assert last_exc is not None
        return None, CorrelatorLLMProviderEvent(
            stage=stage,
            round_number=round_number,
            provider=provider,
            outcome="failed",
            error_category=_categorize_error(last_exc),
            error_message=_sanitize_error(last_exc, secrets),
        )

    async def ainvoke_structured(
        self,
        *,
        stage: Literal["investigate", "correlate"],
        round_number: int,
        system_prompt: str,
        user_payload: dict[str, Any],
        schema_cls: type[SchemaT],
    ) -> tuple[
        SchemaT | None,
        str | None,
        list[CorrelatorLLMProviderEvent],
    ]:
        messages: list[AnyMessage] = [
            SystemMessage(content=system_prompt),
            HumanMessage(
                content=(
                    "<untrusted_telemetry_json>\n"
                    f"{json.dumps(user_payload, default=str)}\n"
                    "</untrusted_telemetry_json>"
                )
            ),
        ]
        events: list[CorrelatorLLMProviderEvent] = []

        if (
            self._groq_client is None
            and self._gemini_client is None
            and self._packet_client is None
            and (self.config.primary is not None or self.config.fallback is not None)
        ):
            for ep in (self.config.primary, self.config.fallback):
                if ep is None:
                    continue
                prov = ep.normalized_provider()
                try:
                    client = _build_endpoint_client(
                        ep,
                        temperature=self.config.temperature,
                        timeout_seconds=self.config.timeout_seconds,
                    )
                except Exception as exc:  # noqa: BLE001
                    events.append(
                        CorrelatorLLMProviderEvent(
                            stage=stage,
                            round_number=round_number,
                            provider=prov,
                            outcome="failed",
                            error_category=_categorize_error(exc),
                            error_message=_sanitize_error(exc, (ep.api_key,)),
                        )
                    )
                    continue

                result, event = await self._attempt_provider(
                    provider=prov,  # type: ignore[arg-type]
                    client=client,
                    stage=stage,
                    round_number=round_number,
                    messages=messages,
                    schema_cls=schema_cls,
                )
                events.append(event)
                if result is not None:
                    return result, prov, events  # type: ignore[return-value]
            return None, None, events

        for provider, resolver, secret in (
            ("groq", self._resolve_groq_safe, self.config.groq_api_key),
            ("gemini", self._resolve_gemini_safe, self.config.gemini_api_key),
            ("packet", self._resolve_packet_safe, self.config.packet_api_key),
        ):
            try:
                client = resolver()
            except Exception as exc:  # noqa: BLE001
                events.append(
                    CorrelatorLLMProviderEvent(
                        stage=stage,
                        round_number=round_number,
                        provider=provider,  # type: ignore[arg-type]
                        outcome="failed",
                        error_category=_categorize_error(exc),
                        error_message=_sanitize_error(exc, (secret,)),
                    )
                )
                continue

            result, event = await self._attempt_provider(
                provider=provider,  # type: ignore[arg-type]
                client=client,
                stage=stage,
                round_number=round_number,
                messages=messages,
                schema_cls=schema_cls,
            )
            events.append(event)
            if result is not None:
                return result, provider, events  # type: ignore[return-value]

        return None, None, events

    async def ainvoke_tool_step(
        self,
        *,
        client: Any,
        tools: list[Any],
        messages: list[AnyMessage],
    ) -> Any:
        bound = client.bind_tools(tools)
        return await _invoke_raw_client(bound, messages, self.config.timeout_seconds)
