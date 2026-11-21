
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.schemas.alerts import AlertSchema
from app.modules.agents.web.services.llm_investigation import (
    generate_web_investigation,
)


def create_alert():
    return AlertSchema(
        alert_id="ALERT-TEST-001",
        rule_id="RULE-TEST-001",
        rule_type="SQLI",
        alert_type="SQL_INJECTION",
        severity="HIGH",
        timestamp=datetime.now(timezone.utc),
        source={"ip": "10.0.0.10"},
        target={"ip": "10.0.0.1"},
        evidence=[],
        details={},
    )


def create_llm_response(content):
    return SimpleNamespace(content=content)


VALID_RESPONSE = """
{
    "summary": "SQL injection attempt detected.",
    "attack_assessment": "The request contains SQL injection indicators.",
    "attack_chain": ["Suspicious request sent to products endpoint."],
    "recommended_actions": ["Review database logs."],
    "limitations": ["Successful exploitation is not confirmed."]
}
"""


class FakeLLM:
    def __init__(self, content):
        self.content = content
        self.received_prompt = None

    def invoke(self, prompt):
        self.received_prompt = prompt
        return create_llm_response(self.content)


def test_generates_investigation(monkeypatch):
    fake_llm = FakeLLM(VALID_RESPONSE)

    monkeypatch.setattr(
        "app.modules.agents.web.services.llm_investigation.build_web_llm",
        lambda: fake_llm,
    )

    result = generate_web_investigation(
        create_alert(),
        {"SQLI": {"findings": ["SQL_INJECTION_ATTEMPT"]}},
    )

    assert result["summary"] == "SQL injection attempt detected."
    assert result["recommended_actions"] == ["Review database logs."]
    assert "SQLI" in fake_llm.received_prompt


def test_rejects_invalid_alert():
    with pytest.raises(ValueError):
        generate_web_investigation(
            "invalid",
            {},
        )


def test_rejects_invalid_analyzer_results():
    with pytest.raises(ValueError):
        generate_web_investigation(
            create_alert(),
            "invalid",
        )


def test_rejects_invalid_json(monkeypatch):
    fake_llm = FakeLLM("This is not JSON")

    monkeypatch.setattr(
        "app.modules.agents.web.services.llm_investigation.build_web_llm",
        lambda: fake_llm,
    )

    with pytest.raises(ValueError):
        generate_web_investigation(create_alert(), {})


def test_rejects_missing_fields(monkeypatch):
    fake_llm = FakeLLM('{"summary": "Some summary"}')

    monkeypatch.setattr(
        "app.modules.agents.web.services.llm_investigation.build_web_llm",
        lambda: fake_llm,
    )

    with pytest.raises(ValueError):
        generate_web_investigation(create_alert(), {})


def test_rejects_wrong_field_types(monkeypatch):
    fake_llm = FakeLLM("""
    {
        "summary": "Summary",
        "attack_assessment": "Assessment",
        "attack_chain": "Not a list",
        "recommended_actions": [],
        "limitations": []
    }
    """)

    monkeypatch.setattr(
        "app.modules.agents.web.services.llm_investigation.build_web_llm",
        lambda: fake_llm,
    )

    with pytest.raises(ValueError):
        generate_web_investigation(create_alert(), {})


def test_extracts_json_from_markdown_response(monkeypatch):
    fake_llm = FakeLLM(
        "```json\n" + VALID_RESPONSE + "\n```"
    )

    monkeypatch.setattr(
        "app.modules.agents.web.services.llm_investigation.build_web_llm",
        lambda: fake_llm,
    )

    result = generate_web_investigation(create_alert(), {})

    assert result["summary"] == "SQL injection attempt detected."
