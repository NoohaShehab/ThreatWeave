"""Tests for the LangGraph Authentication Agent."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest
from langchain_core.messages import AIMessage, ToolMessage

from app.modules.agents.authentication.agent import (
    AuthDraft,
    AuthFinding,
    ainvestigate_authentication,
    investigate_authentication,
)
from app.modules.agents.authentication.mock_logs import (
    CONFIRMED_COMPROMISE_LOGS,
    FAILED_BRUTE_FORCE_LOGS,
    INSUFFICIENT_EVIDENCE_LOGS,
    MOCK_AUTH_LOGS,
    SCENARIO_CONFIRMED_COMPROMISE,
    SCENARIO_FAILED_BRUTE_FORCE,
    SCENARIO_INSUFFICIENT_EVIDENCE,
    SCENARIO_SOURCE_IPS,
)
from app.modules.agents.authentication.repository import (
    MockAuthLogRepository,
)
from app.modules.agents.authentication.tools import build_auth_tools
from app.schemas.alerts import AlertSchema, Source, Target
from app.schemas.investigations import InvestigationResultSchema


ALERT_TIMES = {
    SCENARIO_FAILED_BRUTE_FORCE: datetime(
        2026, 11, 20, 10, 5, tzinfo=timezone.utc
    ),
    SCENARIO_CONFIRMED_COMPROMISE: datetime(
        2026, 11, 20, 10, 15, tzinfo=timezone.utc
    ),
    SCENARIO_INSUFFICIENT_EVIDENCE: datetime(
        2026, 11, 20, 10, 25, tzinfo=timezone.utc
    ),
}


def make_alert(
    scenario: str,
    *,
    source_ip: str | None = None,
) -> AlertSchema:
    return AlertSchema(
        alert_id=f"ALT-AUTH-{scenario}",
        rule_id="SSH-BRUTE-001",
        rule_type="sigma",
        alert_type="ssh_brute_force",
        severity="high",
        timestamp=ALERT_TIMES.get(
            scenario,
            datetime(2026, 11, 20, 10, 5, tzinfo=timezone.utc),
        ),
        source=Source(
            ip=source_ip or SCENARIO_SOURCE_IPS[scenario]
        ),
        target=Target(
            ip="192.0.2.20",
            asset="linux-server-01",
        ),
        details={
            "failed_attempts": 8,
            "time_window": "3 minutes",
        },
    )


class FakeStructuredOutput:
    def __init__(self, draft: AuthDraft):
        self.draft = draft

    def invoke(self, messages):
        return self.draft


class FakeAuthLLM:
    """Deterministic stand-in for ChatGroq.

    The first call requests tools. The second call concludes the
    investigation. Structured output returns the supplied draft.
    """

    def __init__(
        self,
        tool_calls: list[dict],
        draft: AuthDraft,
    ):
        self.tool_calls = tool_calls
        self.draft = draft
        self.investigate_calls = 0
        self.bind_calls = 0
        self.received_messages = []

    def bind_tools(self, tools, **kwargs):
        self.bind_calls += 1
        return self

    def invoke(self, messages):
        self.investigate_calls += 1
        self.received_messages.append(list(messages))

        if self.investigate_calls == 1:
            return AIMessage(
                content="",
                tool_calls=self.tool_calls,
            )

        return AIMessage(content="Investigation complete.")

    def with_structured_output(self, schema, **kwargs):
        assert schema is AuthDraft
        return FakeStructuredOutput(self.draft)


def make_tool_calls(source_ip: str) -> list[dict]:
    return [
        {
            "name": "get_auth_events_by_ip",
            "args": {"source_ip": source_ip},
            "id": "call-auth-events",
        },
        {
            "name": "check_post_login_activity",
            "args": {"source_ip": source_ip},
            "id": "call-post-login",
        },
    ]


def make_draft(
    assessment: str,
    confidence: float,
    event_ids: list[str],
    *,
    missing_evidence: list[str] | None = None,
    recommended_actions: list[str] | None = None,
) -> AuthDraft:
    return AuthDraft(
        assessment=assessment,
        findings=[
            AuthFinding(
                text=(
                    "Observed authentication activity requiring "
                    "analyst review."
                ),
                event_ids=event_ids,
            )
        ],
        confidence=confidence,
        missing_evidence=missing_evidence or [],
        recommended_actions=(
            recommended_actions
            if recommended_actions is not None
            else [
                "Review the cited authentication events.",
                "Correlate with host and network telemetry.",
            ]
        ),
    )


def run_scenario(
    scenario: str,
    draft: AuthDraft,
    *,
    source_ip: str | None = None,
):
    alert = make_alert(scenario, source_ip=source_ip)
    repository = MockAuthLogRepository()

    llm = FakeAuthLLM(
        tool_calls=make_tool_calls(str(alert.source.ip)),
        draft=draft,
    )

    result = investigate_authentication(
        alert=alert,
        repository=repository,
        llm=llm,
    )

    return alert, result


def test_mock_logs_have_required_fields():
    required_fields = {
        "event_id",
        "timestamp",
        "source_ip",
        "username",
        "event_type",
        "raw_message",
    }

    assert len(MOCK_AUTH_LOGS) == (
        len(FAILED_BRUTE_FORCE_LOGS)
        + len(CONFIRMED_COMPROMISE_LOGS)
        + len(INSUFFICIENT_EVIDENCE_LOGS)
    )

    for event in MOCK_AUTH_LOGS:
        assert required_fields.issubset(event)

        assert isinstance(event["event_id"], str)
        assert isinstance(event["timestamp"], str)
        assert isinstance(event["source_ip"], str)
        assert isinstance(event["username"], str)
        assert isinstance(event["event_type"], str)
        assert isinstance(event["raw_message"], str)


def test_failed_brute_force_scenario_has_no_successful_login():
    repository = MockAuthLogRepository()
    source_ip = SCENARIO_SOURCE_IPS[SCENARIO_FAILED_BRUTE_FORCE]

    events = repository.get_auth_events_by_ip(source_ip)

    assert len(events) == len(FAILED_BRUTE_FORCE_LOGS)
    assert all(
        event["event_type"] == "failed_password"
        for event in events
    )
    assert repository.get_post_login_activity(source_ip) == []


def test_compromise_scenario_has_accepted_login_and_sudo():
    repository = MockAuthLogRepository()
    source_ip = SCENARIO_SOURCE_IPS[SCENARIO_CONFIRMED_COMPROMISE]

    events = repository.get_auth_events_by_ip(source_ip)
    post_login = repository.get_post_login_activity(source_ip)

    assert "accepted_password" in {
        event["event_type"]
        for event in events
    }

    assert post_login
    assert any(
        event["event_type"] == "sudo_command"
        for event in post_login
    )
    assert {
        event["event_id"]
        for event in post_login
    }.issubset({
        event["event_id"]
        for event in events
    })


def test_insufficient_evidence_scenario_has_orphan_session_event():
    repository = MockAuthLogRepository()
    source_ip = SCENARIO_SOURCE_IPS[SCENARIO_INSUFFICIENT_EVIDENCE]

    events = repository.get_auth_events_by_ip(source_ip)

    assert len(events) == 1
    assert events[0]["event_id"] == "auth-ins-001"
    assert events[0]["event_type"] == "session_opened"
    assert "Accepted password" not in events[0]["raw_message"]
    assert repository.get_post_login_activity(source_ip) == []


def test_tools_return_evidence_records_and_enforce_scope():
    repository = MockAuthLogRepository()
    source_ip = SCENARIO_SOURCE_IPS[SCENARIO_CONFIRMED_COMPROMISE]

    tools = {
        auth_tool.name: auth_tool
        for auth_tool in build_auth_tools(
            repository,
            allowed_source_ip=source_ip,
        )
    }

    events = tools["get_auth_events_by_ip"].invoke({
        "source_ip": source_ip,
    })

    assert events
    assert all(
        {
            "event_id",
            "timestamp",
            "raw_message",
        }.issubset(event)
        for event in events
    )

    post_login = tools["check_post_login_activity"].invoke({
        "source_ip": source_ip,
    })

    assert any(
        event["event_type"] == "sudo_command"
        for event in post_login
    )

    with pytest.raises(
        ValueError,
        match="outside the alert scope",
    ):
        tools["get_auth_events_by_ip"].invoke({
            "source_ip": SCENARIO_SOURCE_IPS[
                SCENARIO_FAILED_BRUTE_FORCE
            ],
        })


def test_repository_rejects_invalid_ip():
    repository = MockAuthLogRepository()

    with pytest.raises(ValueError):
        repository.get_auth_events_by_ip("not-an-ip")


def test_brute_force_agent_reports_attempted_attack():
    draft = make_draft(
        assessment="attempted_attack",
        confidence=0.86,
        event_ids=[
            "auth-bf-001",
            "auth-bf-002",
            "auth-bf-003",
        ],
        missing_evidence=[
            "No successful login was observed in the supplied logs."
        ],
    )

    alert, result = run_scenario(
        SCENARIO_FAILED_BRUTE_FORCE,
        draft,
    )

    validated = InvestigationResultSchema.model_validate(
        result.model_dump()
    )

    assert validated.model_dump() == result.model_dump()
    assert result.alert_id == alert.alert_id
    assert result.agent_id == "authentication_agent"
    assert result.status == "completed"
    assert result.details["assessment"] == "attempted_attack"
    assert result.confidence == pytest.approx(0.86)
    assert result.findings
    assert "auth-bf-001" in result.findings[0]
    assert {
        event["event_id"]
        for event in result.evidence
    } == {
        event["event_id"]
        for event in FAILED_BRUTE_FORCE_LOGS
    }


def test_compromise_agent_reports_accepted_login_and_sudo():
    draft = make_draft(
        assessment="compromise",
        confidence=0.93,
        event_ids=[
            "auth-cmp-006",
            "auth-cmp-008",
        ],
    )

    alert, result = run_scenario(
        SCENARIO_CONFIRMED_COMPROMISE,
        draft,
    )

    InvestigationResultSchema.model_validate(result.model_dump())

    assert result.alert_id == alert.alert_id
    assert result.status == "completed"
    assert result.details["assessment"] == "compromise"
    assert result.confidence == pytest.approx(0.93)

    evidence_ids = {
        event["event_id"]
        for event in result.evidence
    }

    assert "auth-cmp-006" in evidence_ids
    assert "auth-cmp-008" in evidence_ids
    assert "auth-cmp-006" in result.findings[0]
    assert "auth-cmp-008" in result.findings[0]


def test_insufficient_evidence_agent_lowers_confidence():
    draft = make_draft(
        assessment="inconclusive",
        confidence=0.8,
        event_ids=["auth-ins-001"],
        missing_evidence=[
            "Preceding authentication records are missing.",
            "No Accepted password event is present.",
        ],
    )

    alert, result = run_scenario(
        SCENARIO_INSUFFICIENT_EVIDENCE,
        draft,
    )

    InvestigationResultSchema.model_validate(result.model_dump())

    assert result.alert_id == alert.alert_id
    assert result.status == "inconclusive"
    assert result.details["assessment"] == "inconclusive"
    assert result.confidence <= 0.4
    assert result.details["missing_evidence"]
    assert result.evidence[0]["event_id"] == "auth-ins-001"
    assert "auth-ins-001" in result.findings[0]


def test_empty_tool_results_are_stringified_for_groq():
    alert = make_alert(SCENARIO_INSUFFICIENT_EVIDENCE)

    draft = make_draft(
        assessment="inconclusive",
        confidence=0.2,
        event_ids=["auth-ins-001"],
        missing_evidence=["No Accepted password event is present."],
    )

    llm = FakeAuthLLM(
        tool_calls=make_tool_calls(str(alert.source.ip)),
        draft=draft,
    )

    investigate_authentication(
        alert=alert,
        repository=MockAuthLogRepository(),
        llm=llm,
    )

    assert len(llm.received_messages) == 2

    tool_messages = [
        message
        for message in llm.received_messages[1]
        if isinstance(message, ToolMessage)
    ]

    assert tool_messages
    assert all(
        isinstance(message.content, str) and message.content
        for message in tool_messages
    )


def test_agent_rejects_hallucinated_event_ids():
    draft = make_draft(
        assessment="attempted_attack",
        confidence=0.8,
        event_ids=["auth-fake-999"],
    )

    with pytest.raises(
        ValueError,
        match="Unknown evidence IDs",
    ):
        run_scenario(
            SCENARIO_FAILED_BRUTE_FORCE,
            draft,
        )


def test_agent_returns_inconclusive_when_no_logs_exist():
    draft = make_draft(
        assessment="compromise",
        confidence=0.95,
        event_ids=["auth-fake-999"],
    )

    alert = make_alert(
        SCENARIO_FAILED_BRUTE_FORCE,
        source_ip="192.0.2.200",
    )

    llm = FakeAuthLLM(
        tool_calls=make_tool_calls(str(alert.source.ip)),
        draft=draft,
    )

    result = investigate_authentication(
        alert=alert,
        repository=MockAuthLogRepository(),
        llm=llm,
    )

    InvestigationResultSchema.model_validate(result.model_dump())

    assert result.status == "inconclusive"
    assert result.confidence == 0.0
    assert result.findings == []
    assert result.evidence == []
    assert result.details["missing_evidence"]


def test_agent_blocks_raw_commands_but_allows_containment():
    draft = make_draft(
        assessment="attempted_attack",
        confidence=0.8,
        event_ids=["auth-bf-001"],
        recommended_actions=[
            "sudo systemctl restart sshd",
            "rm -rf /var/log/auth.log",
            "Run `sudo ufw deny from 203.0.113.50`",
            "Block source IP 203.0.113.50 pending analyst approval.",
            "Disable account deploy pending analyst approval.",
            "Isolate host linux-server-01 pending analyst approval.",
            "Review the source IP reputation.",
        ],
    )

    _, result = run_scenario(
        SCENARIO_FAILED_BRUTE_FORCE,
        draft,
    )

    assert result.details["recommendations_sanitized"] is True
    assert not any(
        "sudo " in action.lower()
        or "ufw " in action.lower()
        or action.lower().startswith("rm ")
        for action in result.recommended_actions
    )
    assert (
        "Block source IP 203.0.113.50 pending analyst approval."
        in result.recommended_actions
    )
    assert (
        "Disable account deploy pending analyst approval."
        in result.recommended_actions
    )
    assert (
        "Isolate host linux-server-01 pending analyst approval."
        in result.recommended_actions
    )
    assert "Review the source IP reputation." in (
        result.recommended_actions
    )


def test_async_agent_returns_valid_result():
    draft = make_draft(
        assessment="compromise",
        confidence=0.91,
        event_ids=[
            "auth-cmp-006",
            "auth-cmp-008",
        ],
    )

    alert = make_alert(SCENARIO_CONFIRMED_COMPROMISE)

    llm = FakeAuthLLM(
        tool_calls=make_tool_calls(str(alert.source.ip)),
        draft=draft,
    )

    result = asyncio.run(
        ainvestigate_authentication(
            alert=alert,
            repository=MockAuthLogRepository(),
            llm=llm,
        )
    )

    InvestigationResultSchema.model_validate(result.model_dump())

    assert result.alert_id == alert.alert_id
    assert result.agent_id == "authentication_agent"
    assert result.status == "completed"
    assert result.details["assessment"] == "compromise"
    assert result.confidence == pytest.approx(0.91)


def test_agent_casts_source_ip_to_string():
    draft = make_draft(
        assessment="attempted_attack",
        confidence=0.8,
        event_ids=["auth-bf-001"],
    )

    alert, result = run_scenario(
        SCENARIO_FAILED_BRUTE_FORCE,
        draft,
    )

    assert isinstance(result.details["source_ip"], str)
    assert result.details["source_ip"] == str(alert.source.ip)
    assert result.details["source_ip"] == (
        SCENARIO_SOURCE_IPS[SCENARIO_FAILED_BRUTE_FORCE]
    )
