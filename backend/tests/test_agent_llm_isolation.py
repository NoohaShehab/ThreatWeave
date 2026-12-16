"""Tests for strict per-agent LLM env isolation and fallback configuration."""

from __future__ import annotations

import pytest

from app.core.llm_config import AgentLLMConfig
from app.modules.agents.network import llm as network_llm
from app.modules.agents.os_agent import llm as os_llm
from app.modules.agents.response import planner as response_planner
from app.modules.agents.web import llm as web_llm
from app.modules.correlation.llm import CorrelatorLLMConfig
from app.modules.orchestration.llm import OrchestratorLLMConfig


def test_agent_llm_config_strictly_ignores_global_keys(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "global-groq")
    monkeypatch.setenv("GEMINI_API_KEY", "global-gemini")
    monkeypatch.setenv("PACKET_API_BASE", "https://api.packet.ai/v1")
    monkeypatch.setenv("PACKET_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")

    cfg = AgentLLMConfig.from_env("WEB")
    assert cfg.primary is None
    assert cfg.fallback is None

    with pytest.raises(ValueError, match="WEB_LLM_PROVIDER"):
        AgentLLMConfig.from_env("WEB", require_primary=True)


def test_agent_llm_config_rejects_partial_endpoint(monkeypatch) -> None:
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", "openai")
    monkeypatch.setenv("NETWORK_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.delenv("NETWORK_LLM_API_KEY", raising=False)

    with pytest.raises(ValueError, match="NETWORK_LLM_API_KEY"):
        AgentLLMConfig.from_env("NETWORK", require_primary=True)


def test_web_agent_uses_dedicated_primary_and_fallback(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "should-not-be-used")
    monkeypatch.setenv("WEB_LLM_PROVIDER", "openai")
    monkeypatch.setenv("WEB_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.setenv("WEB_LLM_API_KEY", "web-primary-key")
    monkeypatch.setenv("WEB_LLM_API_BASE", "https://api.packet.ai/v1/")
    monkeypatch.setenv("WEB_FALLBACK_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("WEB_FALLBACK_LLM_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("WEB_FALLBACK_LLM_API_KEY", "web-fallback-key")

    captured: dict[str, object] = {}

    class FakeRouter:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    class FakeChatLiteLLMRouter:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

    monkeypatch.setattr(web_llm, "Router", FakeRouter)
    monkeypatch.setattr(web_llm, "ChatLiteLLMRouter", FakeChatLiteLLMRouter)

    web_llm.build_web_llm()
    model_list = captured["model_list"]
    assert isinstance(model_list, list)
    assert len(model_list) == 2
    assert model_list[0]["litellm_params"]["model"] == "openai/DeepSeek-V4.1-Flash-1017"
    assert model_list[0]["litellm_params"]["api_key"] == "web-primary-key"
    assert model_list[0]["litellm_params"]["api_base"] == "https://api.packet.ai/v1"
    assert model_list[1]["litellm_params"]["model"] == "gemini/gemini-2.5-flash"
    assert model_list[1]["litellm_params"]["api_key"] == "web-fallback-key"
    assert captured["fallbacks"] == [{"web-primary": ["web-fallback"]}]


def test_network_agent_uses_dedicated_key_even_for_groq(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "global-groq")
    monkeypatch.setenv("NETWORK_LLM_PROVIDER", "groq")
    monkeypatch.setenv("NETWORK_LLM_MODEL", "openai/gpt-oss-20b")
    monkeypatch.setenv("NETWORK_LLM_API_KEY", "network-only-key")
    monkeypatch.setenv("NETWORK_FALLBACK_LLM_PROVIDER", "openai")
    monkeypatch.setenv("NETWORK_FALLBACK_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.setenv("NETWORK_FALLBACK_LLM_API_KEY", "network-fb-key")
    monkeypatch.setenv("NETWORK_FALLBACK_LLM_API_BASE", "https://api.packet.ai/v1")

    calls: list[dict[str, object]] = []

    class FakeChatModel:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.fallbacks = None

        def with_fallbacks(self, items):
            self.fallbacks = items
            return self

    def fake_init_chat_model(**kwargs):
        calls.append(kwargs)
        return FakeChatModel(**kwargs)

    monkeypatch.setattr(network_llm, "init_chat_model", fake_init_chat_model)

    model = network_llm.build_network_llm()
    assert len(calls) == 2
    assert calls[0]["model_provider"] == "groq"
    assert calls[0]["api_key"] == "network-only-key"
    assert calls[1]["model_provider"] == "openai"
    assert calls[1]["model"] == "deepseek-ai-deepseek-v4-1-flash-1017"
    assert calls[1]["api_key"] == "network-fb-key"
    assert calls[1]["base_url"] == "https://api.packet.ai/v1"
    assert model.fallbacks is not None


def test_os_agent_includes_dedicated_fallback_endpoint(monkeypatch) -> None:
    monkeypatch.setenv("OS_LLM_PROVIDER", "openai")
    monkeypatch.setenv("OS_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.setenv("OS_LLM_API_KEY", "os-primary-key")
    monkeypatch.setenv("OS_LLM_API_BASE", "https://api.packet.ai/v1")
    monkeypatch.setenv("OS_FALLBACK_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("OS_FALLBACK_LLM_MODEL", "gemini-2.5-flash")
    monkeypatch.setenv("OS_FALLBACK_LLM_API_KEY", "os-fb-key")

    created: list[dict[str, object]] = []

    class FakeChatLiteLLM:
        def __init__(self, **kwargs):
            created.append(kwargs)
            self.model = kwargs["model"]

    monkeypatch.setattr(os_llm, "ChatLiteLLM", FakeChatLiteLLM)

    chain = os_llm.build_os_llm_chain()
    assert [m.model for m in chain] == [
        "openai/DeepSeek-V4.1-Flash-1017",
        "gemini/gemini-2.5-flash",
    ]
    assert created[0]["api_key"] == "os-primary-key"
    assert created[0]["api_base"] == "https://api.packet.ai/v1"
    assert created[1]["api_key"] == "os-fb-key"


def test_correlator_orchestrator_and_response_isolation(monkeypatch) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "global-groq")
    monkeypatch.setenv("GEMINI_API_KEY", "global-gemini")

    monkeypatch.setenv("CORRELATOR_LLM_PROVIDER", "openai")
    monkeypatch.setenv("CORRELATOR_LLM_MODEL", "DeepSeek-V4.1-Flash-1017")
    monkeypatch.setenv("CORRELATOR_LLM_API_KEY", "corr-key")
    monkeypatch.setenv("CORRELATOR_LLM_API_BASE", "https://api.packet.ai/v1")
    monkeypatch.setenv("CORRELATOR_FALLBACK_LLM_PROVIDER", "groq")
    monkeypatch.setenv("CORRELATOR_FALLBACK_LLM_MODEL", "openai/gpt-oss-20b")
    monkeypatch.setenv("CORRELATOR_FALLBACK_LLM_API_KEY", "corr-fb-key")

    corr_cfg = CorrelatorLLMConfig.from_env()
    assert corr_cfg.primary is not None
    assert corr_cfg.primary.api_key == "corr-key"
    assert corr_cfg.primary.api_base == "https://api.packet.ai/v1"
    assert corr_cfg.fallback is not None
    assert corr_cfg.fallback.api_key == "corr-fb-key"

    orch_cfg = OrchestratorLLMConfig.from_env()
    assert orch_cfg.primary is None
    assert orch_cfg.fallback is None

    # Response agent returns None when RESPONSE_LLM_* is unset (ignores GROQ_API_KEY).
    assert response_planner._build_default_llm() is None

    monkeypatch.setenv("RESPONSE_LLM_PROVIDER", "groq")
    monkeypatch.setenv("RESPONSE_LLM_MODEL", "llama-3.3-70b-versatile")
    monkeypatch.setenv("RESPONSE_LLM_API_KEY", "resp-key")
    resp_llm = response_planner._build_default_llm()
    assert resp_llm is not None
