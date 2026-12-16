"""Unit tests for OS Agent LLM provider configuration."""

from __future__ import annotations

import pytest

from app.modules.agents.os_agent import llm as llm_module


PACKET_BASE = "https://api.packet.ai/v1"
PACKET_MODEL = "DeepSeek-V4.1-Flash-1017"


def capture_chat_litellm(monkeypatch) -> list[dict]:
    created: list[dict] = []

    class FakeChatLiteLLM:
        def __init__(self, **kwargs):
            created.append(dict(kwargs))
            self.model = kwargs["model"]

    monkeypatch.setattr(llm_module, "ChatLiteLLM", FakeChatLiteLLM)
    return created


def configure_packet(monkeypatch) -> None:
    monkeypatch.setenv("OS_LLM_PROVIDER", "openai")
    monkeypatch.setenv("OS_LLM_API_BASE", PACKET_BASE)
    monkeypatch.setenv("OS_LLM_API_KEY", "packet-key")
    monkeypatch.setenv("OS_LLM_MODEL", PACKET_MODEL)
    monkeypatch.delenv("OS_LLM_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("OS_LLM_FALLBACK_MODELS", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)


def test_build_os_llm_routes_packet_ai_openai_compatible(monkeypatch) -> None:
    created = capture_chat_litellm(monkeypatch)
    configure_packet(monkeypatch)

    llm_module.build_os_llm()

    assert len(created) == 1
    kwargs = created[0]
    assert kwargs["model"] == f"openai/{PACKET_MODEL}"
    # Exact casing is preserved (Packet.ai model IDs are case-sensitive).
    assert kwargs["model"] == "openai/DeepSeek-V4.1-Flash-1017"
    assert "deepseek" not in kwargs["model"]
    assert kwargs["api_base"] == PACKET_BASE
    assert kwargs["api_key"] == "packet-key"
    # reasoning_effort is only a gpt-oss default.
    assert "model_kwargs" not in kwargs


def test_build_os_llm_does_not_double_prefix_openai(monkeypatch) -> None:
    created = capture_chat_litellm(monkeypatch)
    configure_packet(monkeypatch)
    monkeypatch.setenv("OS_LLM_MODEL", f"openai/{PACKET_MODEL}")

    llm_module.build_os_llm()

    assert created[0]["model"] == f"openai/{PACKET_MODEL}"


def test_build_os_llm_chain_has_no_groq_fallbacks_for_packet(
    monkeypatch,
) -> None:
    created = capture_chat_litellm(monkeypatch)
    configure_packet(monkeypatch)

    chain = llm_module.build_os_llm_chain()

    assert [model.model for model in chain] == [f"openai/{PACKET_MODEL}"]
    assert len(created) == 1
    assert created[0]["model"] == f"openai/{PACKET_MODEL}"


def test_build_os_llm_requires_os_api_key_for_packet(monkeypatch) -> None:
    capture_chat_litellm(monkeypatch)
    configure_packet(monkeypatch)
    monkeypatch.delenv("OS_LLM_API_KEY", raising=False)

    with pytest.raises(ValueError, match="OS_LLM_API_KEY"):
        llm_module.build_os_llm()


def test_build_os_llm_groq_configuration_is_unchanged(monkeypatch) -> None:
    created = capture_chat_litellm(monkeypatch)
    monkeypatch.delenv("OS_LLM_API_BASE", raising=False)
    monkeypatch.setenv("OS_LLM_PROVIDER", "groq")
    monkeypatch.setenv("OS_LLM_MODEL", "openai/gpt-oss-20b")
    monkeypatch.setenv("OS_LLM_API_KEY", "os-groq-key")
    monkeypatch.delenv("OS_LLM_REASONING_EFFORT", raising=False)
    monkeypatch.delenv("OS_LLM_FALLBACK_MODELS", raising=False)

    llm_module.build_os_llm()

    kwargs = created[0]
    assert kwargs["model"] == "groq/openai/gpt-oss-20b"
    assert "api_base" not in kwargs
    assert kwargs["api_key"] == "os-groq-key"
    assert kwargs["model_kwargs"] == {"reasoning_effort": "low"}


def test_build_os_llm_chain_keeps_groq_fallbacks(monkeypatch) -> None:
    capture_chat_litellm(monkeypatch)
    monkeypatch.delenv("OS_LLM_API_BASE", raising=False)
    monkeypatch.setenv("OS_LLM_PROVIDER", "groq")
    monkeypatch.setenv("OS_LLM_MODEL", "openai/gpt-oss-20b")
    monkeypatch.setenv("OS_LLM_API_KEY", "os-groq-key")
    monkeypatch.delenv("OS_LLM_FALLBACK_MODELS", raising=False)

    chain = llm_module.build_os_llm_chain()

    assert [model.model for model in chain] == [
        "groq/openai/gpt-oss-20b",
        "groq/openai/gpt-oss-safeguard-20b",
        "groq/openai/gpt-oss-120b",
    ]


def test_structured_output_chain_has_json_schema_and_function_calling_fallback() -> None:
    """The synthesis chain must retry with function calling after strict JSON."""

    calls: list[tuple[type, str, dict]] = []

    class FakeModel:
        def with_structured_output(self, schema, **kwargs):
            calls.append((schema, kwargs.get("method"), dict(kwargs)))
            return object()

    from app.modules.agents.os_agent import agent as agent_module

    runnables = agent_module._build_structured_runnables(
        [FakeModel(), FakeModel()]
    )

    assert [method for _, method, _ in calls] == [
        "json_schema",
        "function_calling",
        "json_schema",
        "function_calling",
    ]
    assert calls[0][0] is agent_module.OSDraft
    assert calls[0][2]["strict"] is True
    assert len(runnables) == 4