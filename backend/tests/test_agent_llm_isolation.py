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


def test_orchestrator_and_correlator_fallback_when_structured_output_rejected() -> None:
    import asyncio
    from langchain_core.language_models import BaseChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.outputs import ChatGeneration, ChatResult
    from pydantic import BaseModel

    from app.modules.correlation.llm import _invoke_structured_client
    from app.modules.orchestration.llm import _invoke_client

    class UnprocessableEntityError(Exception):
        pass

    class DemoSchema(BaseModel):
        answer: str

    class RejectStructuredModel(BaseChatModel):
        @property
        def _llm_type(self) -> str:
            return "fake"

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            return ChatResult(
                generations=[ChatGeneration(message=AIMessage(content='{"answer": "ok"}'))]
            )

        def with_structured_output(self, schema, **kwargs):
            class _FailRunnable:
                async def ainvoke(self, _messages):
                    raise UnprocessableEntityError("response_format json_schema unsupported")

            return _FailRunnable()

    model = RejectStructuredModel()
    orch_out = asyncio.run(_invoke_client(model, [], DemoSchema, 5.0))
    corr_out = asyncio.run(_invoke_structured_client(model, [], DemoSchema, 5.0))
    assert orch_out.answer == "ok"
    assert corr_out.answer == "ok"


def test_orchestrator_routing_accepts_openai_provider_and_reports_configured_providers() -> None:
    import asyncio
    from datetime import datetime, timezone

    from app.modules.orchestration.models import (
        AgentExecutionRecord,
        FollowUpPlanDraft,
        LLMProviderEvent,
        OrchestratorDependencies,
        RoutingPlanDraft,
    )
    from app.modules.orchestration.routing import plan_followup_tasks, plan_initial_tasks
    from app.schemas.alerts import AlertSchema, Source, Target
    from app.schemas.investigations import InvestigationResultSchema

    class FakeOpenAIRouter:
        async def ainvoke_structured(self, *, stage, round_number, schema_cls, **_kwargs):
            if stage == "triage":
                return (
                    RoutingPlanDraft(
                        selected_agents=["web"],
                        is_ambiguous=False,
                        reasoning="Web SSTI alert requires Web Agent.",
                    ),
                    "openai",
                    [LLMProviderEvent(stage="triage", round_number=0, provider="openai", outcome="succeeded")],
                )
            return (
                FollowUpPlanDraft(
                    should_followup=False,
                    reasoning="Evidence sufficient.",
                    tasks=[],
                ),
                "openai",
                [LLMProviderEvent(stage="review", round_number=round_number, provider="openai", outcome="succeeded")],
            )

    class FailingOpenAIRouter:
        async def ainvoke_structured(self, *, stage, round_number, **_kwargs):
            return (
                None,
                None,
                [
                    LLMProviderEvent(
                        stage=stage,
                        round_number=round_number,
                        provider="openai",
                        outcome="failed",
                        error_category="llm_error",
                        error_message="boom",
                    )
                ],
            )

    alert = AlertSchema(
        alert_id="ALT-OPENAI-1",
        rule_id="W-06",
        rule_type="web",
        alert_type="ssti",
        severity="high",
        timestamp=datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc),
        source=Source(ip="10.0.0.5"),
        target=Target(ip="10.0.0.10", asset="web-server"),
        details={"source_ip": "10.0.0.5"},
    )
    deps = OrchestratorDependencies()

    initial = asyncio.run(plan_initial_tasks(alert, deps, FakeOpenAIRouter()))
    assert initial.retry_required is False
    assert initial.decision_source == "openai"
    assert [task.agent_key for task in initial.tasks] == ["web"]

    followup = asyncio.run(
        plan_followup_tasks(
            root_alert=alert,
            current_round=0,
            max_followup_rounds=2,
            current_results=[
                InvestigationResultSchema(
                    result_id="RES-1",
                    alert_id="ALT-OPENAI-1",
                    agent_id="WEB",
                    status="completed",
                    confidence=0.8,
                    findings=["SSTI payload observed in GET parameter."],
                    evidence=[{"event_id": "EV-1"}],
                )
            ],
            current_outcomes=[
                AgentExecutionRecord(
                    task_key="web|ssti",
                    agent_id="WEB",
                    agent_key="web",
                    round_number=0,
                    execution_status="COMPLETED",
                    result_id="RES-1",
                )
            ],
            dispatched_keys={"web|ssti"},
            deps=deps,
            llm_router=FakeOpenAIRouter(),
        )
    )
    assert followup.retry_required is False
    assert followup.decision.decision_source == "openai"
    assert followup.decision.action == "stop"

    failed = asyncio.run(plan_initial_tasks(alert, deps, FailingOpenAIRouter()))
    assert failed.retry_required is True
    assert failed.stop_reason == "All Orchestrator LLM providers (openai) failed during initial alert triage."


def test_network_llm_falls_back_to_litellm_when_langchain_openai_missing(monkeypatch) -> None:
    from langchain_litellm import ChatLiteLLM

    monkeypatch.setenv("NETWORK_LLM_PROVIDER", "openai")
    monkeypatch.setenv("NETWORK_LLM_MODEL", "deepseek-v4.1-flash:free")
    monkeypatch.setenv("NETWORK_LLM_API_KEY", "net-thk-key")
    monkeypatch.setenv("NETWORK_LLM_API_BASE", "https://tokenharbor.ai/v1")
    monkeypatch.delenv("NETWORK_FALLBACK_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("NETWORK_FALLBACK_LLM_MODEL", raising=False)
    monkeypatch.delenv("NETWORK_FALLBACK_LLM_API_KEY", raising=False)

    def raise_import_error(**_kwargs):
        raise ImportError("No module named 'langchain_openai'")

    monkeypatch.setattr(network_llm, "init_chat_model", raise_import_error)

    model = network_llm.build_network_llm()
    assert isinstance(model, ChatLiteLLM)
    assert model.model == "openai/deepseek-v4.1-flash:free"
    assert model.api_base == "https://tokenharbor.ai/v1"
