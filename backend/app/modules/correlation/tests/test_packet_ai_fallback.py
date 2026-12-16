"""Tests for Three-Provider LLM Fallback: Groq -> Gemini -> Packet AI."""
from __future__ import annotations

import asyncio
from typing import Any

from pydantic import BaseModel
import pytest

from app.modules.correlation.llm import (
    CorrelatorLLMConfig,
    CorrelatorLLMRouter,
    _normalize_packet_model,
)


class _DummySchema(BaseModel):
    answer: str


class _FakeStructuredClient:
    def __init__(self, result: Any = None, exc: Exception | None = None) -> None:
        self._result = result
        self._exc = exc
        self.calls = 0

    def with_structured_output(self, schema_cls: Any) -> _FakeStructuredClient:
        return self

    async def ainvoke(self, messages: Any) -> Any:
        self.calls += 1
        if self._exc is not None:
            raise self._exc
        return self._result


def test_packet_config_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PACKET_API_KEY_correlator", "pkt-secret-123")
    monkeypatch.setenv("PACKET_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.setenv("PACKET_API_BASE", "https://api.packet.ai/v1")

    cfg = CorrelatorLLMConfig.from_env()
    assert cfg.packet_api_key == "pkt-secret-123"
    assert cfg.packet_model == "DeepSeek-V4.1-Flash-1017"
    assert cfg.packet_api_base == "https://api.packet.ai/v1"
    assert _normalize_packet_model(cfg.packet_model) == "openai/DeepSeek-V4.1-Flash-1017"


def test_groq_primary_used_without_fallback() -> None:
    groq = _FakeStructuredClient(result=_DummySchema(answer="from_groq"))
    gemini = _FakeStructuredClient(result=_DummySchema(answer="from_gemini"))
    packet = _FakeStructuredClient(result=_DummySchema(answer="from_packet"))

    cfg = CorrelatorLLMConfig(
        groq_api_key="g-key",
        groq_model="llama",
        gemini_api_key="gem-key",
        gemini_model="gemini-2.5-flash",
        packet_api_key="pkt-key",
        packet_model="DeepSeek-V4.1-Flash-1017",
        max_retries=0,
    )
    router = CorrelatorLLMRouter(
        cfg, groq_client=groq, gemini_client=gemini, packet_client=packet
    )
    res, provider, events = asyncio.run(
        router.ainvoke_structured(
            stage="correlate",
            round_number=1,
            system_prompt="sys",
            user_payload={"k": "v"},
            schema_cls=_DummySchema,
        )
    )
    assert res is not None and res.answer == "from_groq"
    assert provider == "groq"
    assert groq.calls == 1 and gemini.calls == 0 and packet.calls == 0
    assert len(events) == 1


def test_groq_and_gemini_fail_falls_back_to_packet() -> None:
    groq = _FakeStructuredClient(exc=RuntimeError("RateLimitError: 429"))
    gemini = _FakeStructuredClient(exc=TimeoutError("Request timed out"))
    packet = _FakeStructuredClient(result=_DummySchema(answer="from_packet"))

    cfg = CorrelatorLLMConfig(
        groq_api_key="g-key",
        groq_model="llama",
        gemini_api_key="gem-key",
        gemini_model="gemini-2.5-flash",
        packet_api_key="pkt-secret-xyz",
        packet_model="DeepSeek-V4.1-Flash-1017",
        max_retries=0,
    )
    router = CorrelatorLLMRouter(
        cfg, groq_client=groq, gemini_client=gemini, packet_client=packet
    )
    res, provider, events = asyncio.run(
        router.ainvoke_structured(
            stage="correlate",
            round_number=1,
            system_prompt="sys",
            user_payload={"k": "v"},
            schema_cls=_DummySchema,
        )
    )
    assert res is not None and res.answer == "from_packet"
    assert provider == "packet"
    assert [e.provider for e in events] == ["groq", "gemini", "packet"]
    assert [e.outcome for e in events] == ["failed", "failed", "succeeded"]


def test_all_providers_fail_sanitizes_secrets() -> None:
    groq = _FakeStructuredClient(exc=RuntimeError("Auth failed g-secret-111"))
    gemini = _FakeStructuredClient(exc=RuntimeError("Auth failed gem-secret-222"))
    packet = _FakeStructuredClient(exc=RuntimeError("Auth failed pkt-secret-333"))

    cfg = CorrelatorLLMConfig(
        groq_api_key="g-secret-111",
        groq_model="llama",
        gemini_api_key="gem-secret-222",
        gemini_model="gemini-2.5-flash",
        packet_api_key="pkt-secret-333",
        packet_model="DeepSeek-V4.1-Flash-1017",
        max_retries=0,
    )
    router = CorrelatorLLMRouter(
        cfg, groq_client=groq, gemini_client=gemini, packet_client=packet
    )
    res, provider, events = asyncio.run(
        router.ainvoke_structured(
            stage="correlate",
            round_number=1,
            system_prompt="sys",
            user_payload={"k": "v"},
            schema_cls=_DummySchema,
        )
    )
    assert res is None
    assert provider is None
    assert len(events) == 3
    for ev in events:
        assert "g-secret-111" not in ev.error_message
        assert "gem-secret-222" not in ev.error_message
        assert "pkt-secret-333" not in ev.error_message


def test_resolve_tool_clients_includes_packet_last() -> None:
    groq = _FakeStructuredClient()
    gemini = _FakeStructuredClient()
    packet = _FakeStructuredClient()
    cfg = CorrelatorLLMConfig(
        groq_api_key="g",
        groq_model="m1",
        gemini_api_key="gem",
        gemini_model="m2",
        packet_api_key="p",
        packet_model="DeepSeek-V4.1-Flash-1017",
    )
    router = CorrelatorLLMRouter(
        cfg, groq_client=groq, gemini_client=gemini, packet_client=packet
    )
    clients = router.resolve_tool_clients()
    assert [p for p, _ in clients] == ["groq", "gemini", "packet"]
